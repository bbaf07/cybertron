"""Connecteur de journaux réels : auth.log (sshd, sudo, su), conn.log de Zeek et lignes rsyslog.

Chaque ligne réelle est traduite dans le schéma déjà utilisé par le pipeline (types ``auth``,
``privilege`` et ``network``), puis validée par ``parser.parse_record`` : signatures, ML, playbooks,
explications et audit fonctionnent sans changement sur les machines du laboratoire.

Formats reconnus :

* syslog classique (``Nov 15 10:00:01 hote sshd[123]: …``), horodatage ISO de rsyslog
  (``2026-11-15T10:00:01.123+01:00 hote sshd[123]: …``) et RFC 5424 (``<38>1 2026-… hote sshd 123 - - …``),
  avec ou sans priorité ``<PRI>`` : c'est ce qu'écrit rsyslog quand il reçoit les journaux d'une autre
  machine ;
* sshd (et ``sshd-session``) : ``Failed …`` (échec), ``Accepted …`` (succès), y compris
  ``message repeated N times: [ … ]`` ;
* sudo : commande accordée (``TTY=… ; USER=… ; COMMAND=…``) ou refusée (``user NOT in sudoers``,
  ``incorrect password attempts``, ``command not allowed``) ;
* su : ``(to root) alice on pts/0`` (accordé), ``FAILED SU (to root) alice on pts/0`` (refusé) ;
* Zeek ``conn.log`` en TSV (en-têtes ``#separator`` et ``#fields``) ou en JSON (une connexion par ligne) ;
* journal d'accès Apache (common, combined, vhost_combined) : brut (source ``apache_access``) ou relayé par
  rsyslog dans ``distant.log`` (source ``syslog``, quel que soit le tag) ; il devient un événement ``http``
  (DVWA : injection SQL, XSS, force brute sur la page de connexion, scans).

Les lignes sans rapport (cron, systemd, sessions PAM…) sont ignorées et comptées ; une ligne qui
ressemble à un format connu mais reste illisible est rejetée et comptée, sans arrêter le flux.

Modes : lecture complète des fichiers (``read_all``) ou suivi en continu comme ``tail -F``
(``follow``), avec reprise après rotation du fichier. L'état de chaque source est écrit dans
``data/connector_status.json`` pour le tableau de bord.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from .parser import LogEvent, ParseError, ParseStats, parse_record
from .store import utc_now

KINDS = ("auth_log", "zeek_conn", "syslog", "apache_access")

# Journal d'accès Apache (formats common, combined et vhost_combined) : DVWA sur la machine protégée.
RE_APACHE = re.compile(r'^(?:(?P<vhost>\S+:\d+)\s+)?(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
                       r'"(?P<method>[A-Z]{3,10})\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+(?P<status>\d{3})\s+'
                       r'(?P<bytes>\d+|-)(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?')
RE_APACHE_TS = re.compile(r"^(?P<d>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<y>\d{4}):(?P<t>\d{2}:\d{2}:\d{2})\s*(?P<z>[+-]\d{4})?$")
MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
                                      "Nov", "Dec"), start=1)}

RE_5424 = re.compile(r"^<\d{1,3}>1\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<tag>\S+)\s+\S+\s+\S+\s+"
                     r"(?:-|\[.*?\])\s?(?P<msg>.*)$")
RE_ISO = re.compile(r"^(?:<\d{1,3}>)?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
                    r"\s+(?P<host>\S+)\s+(?P<tag>[^\s:\[]+)(?:\[\d+\])?:\s?(?P<msg>.*)$")
RE_BSD = re.compile(r"^(?:<\d{1,3}>)?(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
                    r"\s+(?P<host>\S+)\s+(?P<tag>[^\s:\[]+)(?:\[\d+\])?:\s?(?P<msg>.*)$")

RE_REPEAT = re.compile(r"^message repeated (?P<n>\d+) times: \[\s*(?P<msg>.*?)\s*\]$")
RE_SSH_FAIL = re.compile(r"^Failed (?:password|publickey|keyboard-interactive(?:/pam)?|none|hostbased) for "
                         r"(?:invalid user )?(?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+) port \d+")
RE_SSH_OK = re.compile(r"^Accepted (?:password|publickey|keyboard-interactive(?:/pam)?|gssapi-with-mic|hostbased) "
                       r"for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+")
RE_SUDO = re.compile(r"^\s*(?P<user>\S+)\s+:\s+(?P<rest>.*)$")
RE_SU_OK = re.compile(r"^(?:\(to (?P<target>\S+)\) (?P<user>\S+) on \S+|Successful su for (?P<target2>\S+) by (?P<user2>\S+))")
RE_SU_FAIL = re.compile(r"^(?:FAILED SU \(to (?P<target>\S+)\) (?P<user>\S+) on \S+|FAILED su for (?P<target2>\S+) by "
                        r"(?P<user2>\S+))")

ZEEK_DEFAULT_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service",
                       "duration", "orig_bytes", "resp_bytes", "conn_state", "local_orig", "local_resp",
                       "missed_bytes", "history", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
                       "tunnel_parents"]


class ConnectorError(ValueError):
    """Section ``connector`` invalide."""


def _local_tz(name: str | None):
    if name:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    return datetime.now().astimezone().tzinfo


def _iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# --------------------------------------------------------------------------- syslog (auth.log, rsyslog)
def split_syslog(line: str, tz=None, year: int | None = None, now: datetime | None = None):
    """(horodatage UTC, hôte, programme, message) ou None si la ligne n'est pas au format syslog."""
    line = line.rstrip("\r\n")
    m = RE_5424.match(line) or RE_ISO.match(line)
    if m:
        text = m["ts"].replace(" ", "T", 1)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        ts = datetime.fromisoformat(text)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=tz or _local_tz(None))
        return ts.astimezone(timezone.utc), m["host"], m["tag"], m["msg"]
    m = RE_BSD.match(line)
    if not m or m["mon"] not in MONTHS:
        return None
    tz = tz or _local_tz(None)
    now = now or datetime.now(tz)
    hh, mm, ss = (int(x) for x in m["time"].split(":"))
    ts = datetime(year or now.year, MONTHS[m["mon"]], int(m["day"]), hh, mm, ss, tzinfo=tz)
    if year is None and ts > now + timedelta(days=1):   # journal de décembre lu en janvier
        ts = ts.replace(year=ts.year - 1)
    return ts.astimezone(timezone.utc), m["host"], m["tag"], m["msg"]


def _sudo(user: str, rest: str) -> dict | None:
    parts = [p.strip() for p in rest.split(" ; ")]
    info = {}
    for p in parts:
        if "=" in p and p.split("=", 1)[0].isupper():
            key, value = p.split("=", 1)
            info[key] = value
    if "COMMAND=" in rest:
        info["COMMAND"] = rest.split("COMMAND=", 1)[1].strip()
    if "COMMAND" not in info:
        return None
    granted = parts[0].startswith("TTY=") or parts[0].startswith("PWD=")
    runas = info.get("USER", "root")
    return {"type": "privilege", "user": user, "command": f"sudo {info['COMMAND']}".strip(),
            "required_level": "root" if runas == "root" else "admin", "granted": granted,
            "reason": "" if granted else parts[0]}


def apache_record(msg: str, tz=None) -> dict | None:
    """Traduit une ligne du journal d'accès Apache en événement ``http`` (None si ce n'en est pas une)."""
    m = RE_APACHE.match(msg.strip())
    if not m:
        return None
    t = RE_APACHE_TS.match(m["ts"])
    if not t or t["mon"] not in MONTHS:
        raise ParseError("horodatage Apache illisible")
    hh, mi, ss = (int(x) for x in t["t"].split(":"))
    if t["z"]:
        sign = 1 if t["z"][0] == "+" else -1
        zone = timezone(sign * timedelta(hours=int(t["z"][1:3]), minutes=int(t["z"][3:])))
    else:
        zone = tz or _local_tz(None)
    ts = datetime(int(t["y"]), MONTHS[t["mon"]], int(t["d"]), hh, mi, ss, tzinfo=zone)
    return {"type": "http", "timestamp": _iso(ts), "src_ip": m["ip"], "method": m["method"], "path": m["path"],
            "status": int(m["status"]), "bytes": 0 if m["bytes"] == "-" else int(m["bytes"]),
            "user_agent": m["ua"] or "", "vhost": (m["vhost"] or "").rsplit(":", 1)[0],
            "origin": "réel", "program": "apache"}


def apache_records(line: str, tz=None) -> list[dict] | None:
    """Ligne brute d'un ``access.log`` (source de type ``apache_access``)."""
    text = line.rstrip("\r\n")
    if not text.strip():
        return None
    rec = apache_record(text, tz)
    if rec is None:
        raise ParseError("ligne Apache illisible")
    return [rec]


def syslog_records(line: str, tz=None, year: int | None = None, now: datetime | None = None) -> list[dict] | None:
    """Traduit une ligne syslog en enregistrements du pipeline.

    Retourne None si la ligne n'est pas concernée (programme ou message sans intérêt), [] jamais.
    Lève ParseError si la ligne a un format syslog reconnu mais un message sshd/sudo/su illisible."""
    parts = split_syslog(line, tz, year, now)
    if parts is None:
        if line.strip():
            raise ParseError("ligne syslog illisible")
        return None
    ts, host, tag, msg = parts
    prog = tag.lower()
    repeat = 1
    m = RE_REPEAT.match(msg)
    if m:
        repeat, msg = min(int(m["n"]), 1000), m["msg"]
    base = {"timestamp": _iso(ts), "host": host, "origin": "réel", "program": prog}
    web = apache_record(msg, tz)       # journal Apache relayé par rsyslog (imfile), quel que soit le tag
    if web is not None:
        return [{**web, "host": host, "syslog_tag": prog}]
    rec = None
    if prog in ("sshd", "sshd-session"):
        f = RE_SSH_FAIL.match(msg)
        ok = RE_SSH_OK.match(msg)
        if f:
            rec = {"type": "auth", "user": f["user"] or "inconnu", "src_ip": f["ip"], "status": "failure"}
        elif ok:
            rec = {"type": "auth", "user": ok["user"], "src_ip": ok["ip"], "status": "success"}
    elif prog == "sudo":
        m = RE_SUDO.match(msg)
        if m and "COMMAND=" in msg and not msg.lstrip().startswith("pam_"):
            rec = _sudo(m["user"], m["rest"])
            if rec is None:
                raise ParseError("ligne sudo illisible")
    elif prog == "su":
        ok, ko = RE_SU_OK.match(msg), RE_SU_FAIL.match(msg)
        if ko:
            target, user = ko["target"] or ko["target2"], ko["user"] or ko["user2"]
            rec = {"type": "privilege", "user": user, "command": f"su {target}", "granted": False,
                   "required_level": "root" if target == "root" else "admin"}
        elif ok:
            target, user = ok["target"] or ok["target2"], ok["user"] or ok["user2"]
            rec = {"type": "privilege", "user": user, "command": f"su {target}", "granted": True,
                   "required_level": "root" if target == "root" else "admin"}
    if rec is None:
        return None
    return [{**base, **rec} for _ in range(repeat)]


# --------------------------------------------------------------------------- Zeek conn.log
@dataclass
class ZeekState:
    fields: list[str] = field(default_factory=lambda: list(ZEEK_DEFAULT_FIELDS))
    separator: str = "\t"
    unset: str = "-"


def _num(value, default=0) -> int:
    if value in (None, "-", "", "(empty)"):
        return default
    return int(float(value))


def zeek_records(line: str, state: ZeekState | None = None) -> list[dict] | None:
    """Traduit une ligne de conn.log (TSV ou JSON) en événement ``network``. En-têtes : None."""
    state = state or ZeekState()
    text = line.rstrip("\r\n")
    if not text.strip():
        return None
    if text.startswith("#"):
        if text.startswith("#separator"):
            sep = text.split(" ", 1)[1].strip()
            state.separator = sep.encode().decode("unicode_escape") if sep.startswith("\\x") else sep
        elif text.startswith("#unset_field"):
            state.unset = text.split(state.separator, 1)[1]
        elif text.startswith("#fields"):
            state.fields = text.split(state.separator)[1:]
        return None
    if text.lstrip().startswith("{"):
        try:
            row = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError("conn.log JSON invalide") from exc
    else:
        values = text.split(state.separator)
        if len(values) < 6:
            raise ParseError("conn.log : colonnes manquantes")
        row = dict(zip(state.fields, values))
    try:
        ts_raw = row["ts"]
        if isinstance(ts_raw, str) and "T" in ts_raw:
            ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
        else:
            ts = datetime.fromtimestamp(float(ts_raw), tz=timezone.utc)
        rec = {"type": "network", "timestamp": _iso(ts), "src_ip": str(row["id.orig_h"]),
               "dst_ip": str(row["id.resp_h"]), "dst_port": _num(row["id.resp_p"]),
               "bytes_out": _num(row.get("orig_bytes")), "bytes_in": _num(row.get("resp_bytes")),
               "requests": 1, "protocol": str(row.get("proto") or "tcp").lower(),
               "origin": "réel", "program": "zeek", "zeek_uid": row.get("uid"),
               "conn_state": row.get("conn_state")}
    except (KeyError, ValueError, TypeError) as exc:
        raise ParseError(f"conn.log : champ illisible ({exc})") from exc
    return [rec]


# --------------------------------------------------------------------------- sources et suivi
@dataclass
class SourceStatus:
    name: str
    kind: str
    path: str
    enabled: bool = True
    exists: bool = False
    lines: int = 0
    events: int = 0
    ignored: int = 0
    rejected: int = 0
    last_event: str | None = None
    last_error: str | None = None


class Source:
    """Un fichier surveillé : position de lecture, état Zeek, compteurs."""

    def __init__(self, name: str, kind: str, path: str, from_start: bool, tz, year):
        if kind not in KINDS:
            raise ConnectorError(f"connector.sources.{name} : type « {kind} » inconnu ({', '.join(KINDS)}).")
        self.kind, self.path, self.from_start = kind, Path(path), from_start
        self.tz, self.year = tz, year
        self.zeek = ZeekState()
        self.status = SourceStatus(name, kind, str(path))
        self._pos: int | None = None
        self._inode = None
        self._partial = ""

    def translate(self, line: str) -> list[dict]:
        self.status.lines += 1
        try:
            if self.kind == "zeek_conn":
                recs = zeek_records(line, self.zeek)
            elif self.kind == "apache_access":
                recs = apache_records(line, self.tz)
            else:
                recs = syslog_records(line, self.tz, self.year)
        except ParseError as exc:
            self.status.rejected += 1
            self.status.last_error = str(exc)
            return []
        if not recs:
            self.status.ignored += 1
            return []
        for r in recs:
            r["source"] = self.status.name
        return recs

    def read_new(self) -> list[str]:
        """Lignes complètes ajoutées depuis la dernière lecture (rotation et troncature gérées)."""
        try:
            st = os.stat(self.path)
        except OSError:
            self.status.exists = False
            return []
        self.status.exists = True
        if self._pos is None:
            self._pos = 0 if self.from_start else st.st_size
            self._inode = st.st_ino
        if st.st_ino != self._inode or st.st_size < self._pos:   # rotation (logrotate) ou fichier vidé
            self._pos, self._inode, self._partial = 0, st.st_ino, ""
            self.zeek = ZeekState()
        if st.st_size == self._pos:
            return []
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self._pos)
                chunk = fh.read()
                self._pos = fh.tell()
        except OSError as exc:
            self.status.last_error = f"lecture impossible : {exc}"
            return []
        data = self._partial + chunk
        lines = data.split("\n")
        self._partial = lines.pop()          # dernière ligne pas encore terminée
        return lines


class RealLogConnector:
    """Lit les sources configurées dans ``connector`` et produit des événements du pipeline."""

    def __init__(self, cfg: dict, from_start: bool | None = None):
        c = (cfg or {}).get("connector") or {}
        self.cfg = cfg
        self.enabled = bool(c.get("enabled", False))
        self.poll = float(c.get("poll_seconds", 1.0))
        tz = _local_tz(c.get("timezone"))
        year = c.get("year")
        start = bool(c.get("from_start", True)) if from_start is None else from_start
        self.sources: list[Source] = []
        self.disabled: list[SourceStatus] = []
        for name, spec in (c.get("sources") or {}).items():
            spec = spec or {}
            if not spec.get("path"):
                raise ConnectorError(f"connector.sources.{name} : chemin « path » manquant.")
            if spec.get("enabled", True):
                self.sources.append(Source(name, spec.get("type", "auth_log"), spec["path"], start, tz, year))
            else:
                self.disabled.append(SourceStatus(name, spec.get("type", "auth_log"), spec["path"], enabled=False,
                                                  exists=Path(spec["path"]).exists()))
        self.stats = ParseStats()
        data_dir = Path((cfg.get("paths") or {}).get("data_dir", "data"))
        self.status_path = Path((cfg.get("paths") or {}).get("connector_status") or data_dir / "connector_status.json")
        self.mode = "arrêté"

    def to_events(self, records: list[dict]) -> list[LogEvent]:
        events = []
        for r in records:
            try:
                events.append(parse_record(r))
                self.stats.accepted += 1
            except ParseError as exc:
                self.stats.reject(str(exc))
        events.sort(key=lambda e: e.ts)
        return events

    def poll_once(self) -> list[dict]:
        out = []
        for src in self.sources:
            for line in src.read_new():
                recs = src.translate(line)
                src.status.events += len(recs)
                if recs:
                    src.status.last_event = recs[-1]["timestamp"]
                out.extend(recs)
        out.sort(key=lambda r: r["timestamp"])
        return out

    def read_all(self) -> list[dict]:
        """Mode lot : lit chaque fichier depuis le début (ou la position courante) jusqu'à la fin."""
        self.mode = "lecture complète"
        records = self.poll_once()
        for src in self.sources:          # dernière ligne sans retour à la ligne final
            if src._partial:
                recs = src.translate(src._partial)
                src._partial = ""
                src.status.events += len(recs)
                records.extend(recs)
        records.sort(key=lambda r: r["timestamp"])
        self.write_status()
        return records

    def follow(self, duration: float | None = None, max_polls: int | None = None,
               sleep=time.sleep) -> Iterator[list[dict]]:
        """Mode suivi (comme ``tail -F``) : rend à chaque tour la liste des nouveaux enregistrements."""
        self.mode = "suivi en continu"
        end = time.monotonic() + duration if duration else None
        polls = 0
        try:
            while True:
                records = self.poll_once()
                self.write_status()
                if records:
                    yield records
                polls += 1
                if (max_polls is not None and polls >= max_polls) or (end is not None and time.monotonic() >= end):
                    break
                sleep(self.poll)
        finally:
            self.mode = "arrêté"
            self.write_status()

    def status(self) -> dict:
        return {"updated_at": utc_now(), "mode": self.mode, "enabled": self.enabled, "pid": os.getpid(),
                "accepted": self.stats.accepted, "rejected": self.stats.rejected,
                "sources": [vars(s.status) for s in self.sources] + [vars(s) for s in self.disabled]}

    def write_status(self) -> None:
        try:
            self.status_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.status_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.status(), ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.status_path)
        except OSError:
            pass


def read_status(cfg: dict) -> dict | None:
    """État écrit par le dernier connecteur lancé (``python -m cybertron ecouter``), ou None."""
    data_dir = Path((cfg.get("paths") or {}).get("data_dir", "data"))
    path = Path((cfg.get("paths") or {}).get("connector_status") or data_dir / "connector_status.json")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def records_to_jsonl(records: list[dict], path: str | Path) -> int:
    """Ajoute des enregistrements (journaux réels normaux) au fichier d'apprentissage."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    return len(records)

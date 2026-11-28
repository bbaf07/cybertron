"""Normalisation et parsing des journaux simulés (doc. technique §4.2).

Le parseur lit une ligne JSON, vérifie les champs obligatoires et leurs types, convertit
l'horodatage en UTC et uniformise les valeurs. Une ligne invalide est rejetée, comptée et
consignée, sans jamais interrompre le flux (exigence de fiabilité §3.2).
"""

from __future__ import annotations

import ipaddress
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

log = logging.getLogger("cybertron.parser")

# Champs obligatoires et types attendus par source
SCHEMAS: dict[str, dict[str, tuple[type, ...]]] = {
    "auth": {"timestamp": (str,), "user": (str,), "src_ip": (str,), "status": (str,)},
    "privilege": {"timestamp": (str,), "user": (str,), "command": (str,), "required_level": (str,),
                  "granted": (bool,)},
    "network": {"timestamp": (str,), "src_ip": (str,), "dst_ip": (str,), "dst_port": (int,),
                "bytes_out": (int,), "requests": (int,)},
    # Requête web (journal d'accès Apache de DVWA, reçu par rsyslog) : path contient aussi les paramètres
    "http": {"timestamp": (str,), "src_ip": (str,), "method": (str,), "path": (str,), "status": (int,)},
}
OPTIONAL_DEFAULTS = {"network": {"bytes_in": 0, "protocol": "tcp"},
                     "http": {"bytes": 0, "user_agent": "", "vhost": ""}}

STATUS_MAP = {"success": "success", "succes": "success", "succès": "success", "ok": "success",
              "failure": "failure", "fail": "failure", "failed": "failure", "échec": "failure", "echec": "failure"}
LEVELS = {"user": 1, "admin": 2, "root": 3}

# Champs de vérité terrain : mis de côté, jamais utilisés pour détecter
TRUTH_FIELDS = ("label", "scenario_id")


class ParseError(ValueError):
    pass


@dataclass
class LogEvent:
    """Événement normalisé, prêt pour le calcul des variables."""

    type: str
    ts: datetime
    fields: dict[str, Any]
    raw: dict[str, Any]
    truth: dict[str, Any] = field(default_factory=dict)

    @property
    def ts_iso(self) -> str:
        return self.ts.isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass
class ParseStats:
    accepted: int = 0
    rejected: int = 0
    reasons: dict[str, int] = field(default_factory=dict)

    def reject(self, reason: str) -> None:
        self.rejected += 1
        self.reasons[reason] = self.reasons.get(reason, 0) + 1


def _parse_ts(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    ts = datetime.fromisoformat(text)
    if ts.tzinfo is None:  # horodatage sans fuseau : considéré comme UTC
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _check_ip(value: str, name: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ParseError(f"{name} invalide") from exc


def parse_record(record: dict[str, Any]) -> LogEvent:
    """Valide et normalise un enregistrement déjà décodé. Lève ParseError si invalide."""
    if not isinstance(record, dict):
        raise ParseError("ligne non objet")
    kind = str(record.get("type", "")).strip().lower()
    if kind not in SCHEMAS:
        raise ParseError("type inconnu")

    fields: dict[str, Any] = {}
    for name, types in SCHEMAS[kind].items():
        if name not in record:
            raise ParseError(f"champ manquant: {name}")
        value = record[name]
        # bool est un sous-type d'int : on l'exclut pour les champs numériques
        if int in types and isinstance(value, bool):
            raise ParseError(f"type invalide: {name}")
        if not isinstance(value, types):
            raise ParseError(f"type invalide: {name}")
        fields[name] = value
    for name, default in OPTIONAL_DEFAULTS.get(kind, {}).items():
        fields[name] = record.get(name, default)

    try:
        ts = _parse_ts(fields.pop("timestamp"))
    except (ValueError, TypeError) as exc:
        raise ParseError("horodatage invalide") from exc

    if kind == "auth":
        status = STATUS_MAP.get(fields["status"].strip().lower())
        if status is None:
            raise ParseError("statut inconnu")
        fields["status"] = status
        fields["user"] = fields["user"].strip().lower()
        fields["src_ip"] = _check_ip(fields["src_ip"], "src_ip")
    elif kind == "privilege":
        fields["user"] = fields["user"].strip().lower()
        level = fields["required_level"].strip().lower()
        if level not in LEVELS:
            raise ParseError("niveau de privilège inconnu")
        fields["required_level"] = level
        fields["command"] = fields["command"].strip()
    elif kind == "http":
        fields["src_ip"] = _check_ip(fields["src_ip"], "src_ip")
        fields["method"] = fields["method"].strip().upper()
        if not 100 <= fields["status"] <= 599:
            raise ParseError("code HTTP hors plage")
        if not isinstance(fields["bytes"], int) or isinstance(fields["bytes"], bool) or fields["bytes"] < 0:
            fields["bytes"] = 0
    else:
        fields["src_ip"] = _check_ip(fields["src_ip"], "src_ip")
        fields["dst_ip"] = _check_ip(fields["dst_ip"], "dst_ip")
        for name in ("dst_port", "bytes_out", "requests"):
            if fields[name] < 0:
                raise ParseError(f"valeur négative: {name}")
        if not 0 <= fields["dst_port"] <= 65535:
            raise ParseError("port hors plage")
        fields["protocol"] = str(fields.get("protocol", "tcp")).lower()

    raw = {k: v for k, v in record.items() if k not in TRUTH_FIELDS}
    truth = {k: record[k] for k in TRUTH_FIELDS if k in record}
    return LogEvent(type=kind, ts=ts, fields=fields, raw=raw, truth=truth)


def parse_line(line: str) -> LogEvent:
    try:
        record = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ParseError("JSON invalide") from exc
    return parse_record(record)


def parse_lines(lines: Iterable[str], stats: ParseStats | None = None) -> Iterator[LogEvent]:
    """Parse un flux de lignes ; ignore (et compte) les lignes défectueuses sans s'arrêter."""
    stats = stats if stats is not None else ParseStats()
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            event = parse_line(line)
        except ParseError as exc:
            stats.reject(str(exc))
            log.warning("Ligne %d rejetée : %s", number, exc)
            continue
        stats.accepted += 1
        yield event


def read_jsonl(path, stats: ParseStats | None = None) -> list[LogEvent]:
    with open(path, encoding="utf-8") as fh:
        return list(parse_lines(fh, stats))

"""Sous-réseaux du laboratoire (mode lab) : liste blanche des adresses acceptées.

Par défaut : plages privées RFC 1918, boucle locale et plages de documentation RFC 5737. La liste est
réglable dans ``lab.networks`` (par exemple le seul sous-réseau isolé des 3 VM). Une entrée qui ferait
entrer une adresse publique routable dans la liste est refusée au démarrage : CyberTron ne peut pas
surveiller, ni bloquer, une machine d'Internet.
"""

from __future__ import annotations

import ipaddress

PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
DOCUMENTATION = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
DEFAULT_NETWORKS = PRIVATE + DOCUMENTATION
_ALLOWED_PARENTS = [ipaddress.ip_network(n) for n in DEFAULT_NETWORKS]


class LabNetworkError(ValueError):
    pass


def parse_networks(values, what: str = "lab.networks") -> list:
    nets = []
    for value in values or []:
        try:
            net = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError as exc:
            raise LabNetworkError(f"{what} : sous-réseau invalide « {value} »") from exc
        if not any(net.version == p.version and net.subnet_of(p) for p in _ALLOWED_PARENTS):
            raise LabNetworkError(f"{what} : « {net} » sort du laboratoire (seules les plages privées RFC 1918, "
                                  "la boucle locale et les plages de documentation RFC 5737 sont permises).")
        nets.append(net)
    return nets


def lab_networks(cfg: dict) -> list:
    return parse_networks((cfg.get("lab") or {}).get("networks") or DEFAULT_NETWORKS)


def in_networks(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in nets)

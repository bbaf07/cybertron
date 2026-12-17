"""Bascule de langue de l'interface web : français (langue source) ou anglais.

Le français reste la langue d'écriture de tout le code. Quand le visiteur choisit l'anglais
(cookie ``ct-lang``), chaque page HTML et chaque réponse JSON de l'interface sont traduites
à la sortie, à partir du dictionnaire ``i18n_en.json`` :

- ``exact`` : texte français -> texte anglais. Les valeurs variables (nombres, dates, heures,
  adresses IP, e-mails, identifiants d'incident) sont remplacées par {0}, {1}... avant la
  recherche, puis remises à leur place dans la traduction.
- ``patterns`` : phrases contenant un texte libre (nom de compte, raison d'une erreur...),
  écrites sous forme d'expression régulière.

Seuls le texte visible et les attributs lisibles (title, aria-label, placeholder, alt,
confirmations) sont traduits ; le contenu des <script>, <style>, <textarea>, <pre> et <code>
ne l'est jamais, pas plus que ce qu'un utilisateur a saisi et qui ne correspond à aucune
entrée du dictionnaire.
"""
from __future__ import annotations

import html
import json
import re
from functools import lru_cache
from pathlib import Path

LANGS = ("fr", "en")
COOKIE = "ct-lang"
DICT_PATH = Path(__file__).with_name("i18n_en.json")

# Valeurs variables, dans l'ordre de priorité de reconnaissance.
_TOKEN = re.compile(
    r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"            # e-mail
    r"|\bINC-[0-9A-Fa-f]{4,}\b"                 # identifiant d'incident
    r"|\bTCK-?[0-9A-Za-z]+\b"                   # identifiant de ticket
    r"|\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b"  # empreinte (hash) hexadécimale
    r"|\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b"  # adresse IPv4 (et CIDR)
    r"|[-+]?\d+(?:[.,:/h-]\d+)*(?:\s?%)?"       # nombres, dates, heures, pourcentages
)
_PLACEHOLDER = re.compile(r"\{(\d+)\}")
_LETTER = re.compile(r"[A-Za-zÀ-ÿ]")
_WORD = re.compile(r"[A-Za-zÀ-ÿ]{2,}")
_PROTECTED = re.compile(r"<(script|style|textarea|pre|code)\b[^>]*>.*?</\1\s*>", re.S | re.I)
_TEXT = re.compile(r">([^<]+)<")
_ATTR = re.compile(r'(\s(?:title|aria-label|placeholder|alt|data-confirm|data-tip|data-busy)=")([^"]*)(")')
_CONFIRM = re.compile(r"(confirm\(')((?:[^'\\]|\\.)*)('\))")
_HTML_LANG = re.compile(r'<html lang="fr"')
_JSON_SKIP = {"href", "url", "id", "ip", "entity", "incident_id", "csrf", "next", "src"}


def normalize(text: str) -> tuple[str, list[str]]:
    """Remplace les valeurs variables par {0}, {1}... et ramène les espaces à un seul."""
    values: list[str] = []

    def sub(m):
        values.append(m.group(0))
        return "{" + str(len(values) - 1) + "}"

    return _TOKEN.sub(sub, " ".join(text.split())), values


@lru_cache(maxsize=1)
def _dictionary() -> tuple[dict, list]:
    try:
        data = json.loads(DICT_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}, []
    patterns = [(re.compile("^" + p + "$", re.S), en) for p, en in data.get("patterns", [])]
    return data.get("exact", {}), patterns


def reload() -> None:
    _dictionary.cache_clear()
    translate.cache_clear()


@lru_cache(maxsize=20000)
def translate(text: str) -> str:
    """Traduit un texte français en anglais ; le renvoie inchangé s'il n'est pas connu."""
    if not text or not _LETTER.search(text):
        return text
    core = text.strip()
    lead, trail = text[: len(text) - len(text.lstrip())], text[len(text.rstrip()):]
    exact, patterns = _dictionary()
    key, values = normalize(core)
    en = exact.get(key)
    if en is not None:
        try:
            return lead + _PLACEHOLDER.sub(lambda m: values[int(m.group(1))], en) + trail
        except IndexError:
            return text
    flat = " ".join(core.split())
    for rx, template in patterns:
        m = rx.match(flat)
        if m:
            parts = [translate(g) if g else "" for g in m.groups()]
            try:
                return lead + _fill(template, parts) + trail
            except (IndexError, KeyError, ValueError):
                return text
    # Listes « a · b », « a ; b », « a + b », « a, b » : traduites morceau par morceau,
    # seulement si chaque morceau est connu (ou n'est qu'un nom, un nombre, un identifiant).
    for sep in (" · ", " ; ", " + ", ", "):
        if sep in flat:
            pieces = flat.split(sep)
            done = [translate(x) for x in pieces]
            if any(a != b for a, b in zip(pieces, done)) and all(
                    a != b or len(_WORD.findall(normalize(a)[0])) <= 1 for a, b in zip(pieces, done)):
                return lead + sep.join(done) + trail
            break
    return text


_OPTIONAL = re.compile(r"\[\[(.*?)\]\]", re.S)


def _fill(template: str, parts: list[str]) -> str:
    """Remplit {0}, {1}... ; un passage [[ ... ]] disparaît si l'une de ses valeurs est vide."""
    def opt(m):
        idx = [int(n) for n in _PLACEHOLDER.findall(m.group(1))]
        return "" if any(not parts[i] for i in idx) else m.group(1)
    return _PLACEHOLDER.sub(lambda m: parts[int(m.group(1))], _OPTIONAL.sub(opt, template))


def _text_node(m) -> str:
    raw = m.group(1)
    plain = html.unescape(raw)
    out = translate(plain)
    return m.group(0) if out == plain else ">" + html.escape(out, quote=False) + "<"


def _attr(m) -> str:
    plain = html.unescape(m.group(2))
    out = translate(plain)
    return m.group(0) if out == plain else m.group(1) + html.escape(out, quote=True) + m.group(3)


def _confirm(m) -> str:
    inner = m.group(2).replace("\\'", "'")
    out = translate(html.unescape(inner))
    if out == html.unescape(inner):
        return m.group(0)
    return m.group(1) + html.escape(out, quote=True).replace("&#x27;", "\\'") + m.group(3)


def _translate_chunk(chunk: str) -> str:
    chunk = _TEXT.sub(_text_node, chunk)
    chunk = _ATTR.sub(_attr, chunk)
    return _CONFIRM.sub(_confirm, chunk)


def translate_html(page: str) -> str:
    """Traduit une page HTML complète, en laissant intacts scripts, styles et zones de saisie."""
    kept: list[str] = []

    def hold(m):
        kept.append(m.group(0))
        return "<\x00%d\x00>" % (len(kept) - 1)   # garde le « < » : le texte qui précède reste repérable

    page = _translate_chunk(_PROTECTED.sub(hold, page))
    page = re.sub("<\x00(\\d+)\x00>", lambda m: kept[int(m.group(1))], page)
    return _HTML_LANG.sub('<html lang="en"', page, count=1)


def translate_json(obj, key: str | None = None):
    """Traduit les chaînes d'une réponse JSON (sauf liens, identifiants et adresses)."""
    if isinstance(obj, str):
        return obj if key in _JSON_SKIP else translate(obj)
    if isinstance(obj, list):
        return [translate_json(x, key) for x in obj]
    if isinstance(obj, dict):
        return {k: translate_json(v, k) for k, v in obj.items()}
    return obj


# Textes que cybertron.js construit lui-même dans le navigateur.
JS_KEYS = ("Recherche", "Page, incident, IP, compte…", "Rechercher", "Aucun résultat pour « {q} ».",
           "Erreur", "journaux", "En pause", "En direct", "Ingérer tout le reste de la journée ?",
           "Déplier le menu", "Réduire le menu")


def js_strings(keys) -> dict:
    """Sous-dictionnaire transmis au JavaScript de la page (textes construits dans le navigateur)."""
    return {k: translate(k) for k in keys}
